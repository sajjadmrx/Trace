# Trace for Windows

![Trace activity map showing a background process accessing files, registry keys and network destinations](assets/banners/activity.png)

Trace is a Windows desktop monitor written in Rust. Select a process to follow its activity, inspect individual events and replay a saved session. All previews use sample data.

**[Download portable EXE](https://github.com/sajjadmrx/Trace/releases/latest/download/Trace.exe)** · **[Download MSI installer](https://github.com/sajjadmrx/Trace/releases/latest/download/Trace.msi)** · [SHA-256 checksums](https://github.com/sajjadmrx/Trace/releases/latest/download/SHA256SUMS.txt)

Run **Trace.msi** to install Trace in **C:\Program Files\Trace** and add a Start menu shortcut for all users. If you installed the per-user MSI from version 0.1.0, uninstall it first from Settings → Apps → Installed apps. The portable EXE needs no installation.

**Administrator access is required.** Both builds request elevation automatically. Approve the Windows UAC prompt or provide administrator credentials when prompted. Canceling the prompt cancels launch. These x64 builds are unsigned.

<div dir="rtl" lang="fa">

تریس فعالیت برنامه‌های ویندوز را روی نقشه و در گزارش رویدادها نمایش می‌دهد. برای اجرای مستقیم، نسخهٔ EXE و برای نصب، نسخهٔ MSI را دانلود کنید. هر دو نسخه هنگام اجرا به‌صورت خودکار دسترسی مدیر را درخواست می‌کنند. اگر نسخهٔ ۰٫۱٫۰ را با فایل MSI نصب کرده‌اید، ابتدا آن را حذف کنید.

</div>

## Get started

Run Trace.exe on 64-bit Windows. It starts in the Firewall view. Leave the app open or minimized for monitoring. Closing it ends capture. It does not install a service or change firewall rules or audit settings.

## Investigate a change

![Trace firewall alert and a log of rule changes](assets/banners/firewall.png)

- Click Firewall live for the global firewall feed. Select Rules only to focus on rule operations. Clear that checkbox to see profile changes and other firewall events.
- Click a destination or log row for Windows event text, the record number, and available fields such as ModifyingApplication, ModifyingUser, RuleName, ApplicationPath, protocol and ports. The modifying program can be a system service. ApplicationPath is the target of the rule. Unknown actor means Windows supplied no modifying executable.
- Firewall alerts are enabled at launch. Test alert sends a sample through the Windows notification area. Windows notification settings may suppress banners. History does not trigger alerts. Startup listings and routine Hyper-V port changes are logged without desktop alerts.
- This reads the Windows Firewall operational channel. It does not record every packet, the Security audit channel, or third-party firewalls. A recorded change does not establish malicious intent.

## Explore activity

![Trace network map with example DNS queries, remote addresses and ports](assets/banners/network.png)

- Click All processes or choose a process on the left. The lines show up to five recent distinct destinations. The sparklines count observed events per second for 24 seconds. A moving point illustrates the relationship, not the amount of traffic.
- Trace samples processes and established IPv4/IPv6 TCP sockets every 750 ms. Short-lived activity can be missed. A TCP endpoint alone does not identify a domain or the direction of initiation.
- Trace requests an ETW session for DNS client results, TCP connect/accept, UDP events and selected-process file and registry operations. Select the process before reproducing the activity. File names can be unresolved or inferred from earlier file events. Provider access and event availability vary. Some events may be lost under load. The same connection can appear in ETW and in a TCP sample.
- DNS answers are independent observations. Apps using private DNS may bypass Windows DNS events. No HTTPS decryption or request body capture. A firewall event without a PID matches by executable name only, including other instances.
- Selecting a different process resets the event category. Search the log for an app that already exited. Use Pause view to inspect a snapshot. Monitoring and desktop alerts continue.

## Inspect requests

Select a process and click **Network** to inspect TCP and UDP transfer events. Click a transfer to see local and remote endpoints and the number of bytes sent and received during the sampling interval. One interval may include multiple requests or only part of one request.

To inspect actual HTTP content, click **Requests** in the toolbar.

- **Open HAR** loads a browser or application HTTP archive. In browser developer tools, open Network, reproduce the request, then export a sanitized HAR. Try the [sample archive](examples/sample.har).
- **Follow HTTP log** reads a growing UTF-8 JSONL file supplied by your app. Write one HAR entry per line and finish each line with a newline. See the [example log](examples/requests.jsonl). This is a separate format from the Trace event export.
- Click a request to compare sent and received data. Each side supports formatted JSON, UTF-8 text, headers, URL-encoded form fields and hex. Copy copies the selected view. Close the inspector to discard the loaded data.

Windows network events do not expose request bodies. The inspector shows only data present in the selected file, independently of the selected Windows process. It does not intercept HTTPS. Standard secret fields are masked where recognized, but files and copied text may still contain private information. Imported bodies are excluded from Trace event exports.

Limits are 32 MiB per archive, 5,000 requests, 2 MiB per log line and 512 KiB per body. Live logs keep a rolling history. Reopen the file after log rotation.

## Save history

The app loads up to 120 recent firewall records and retains 2,000 firewall events plus 20,000 other events in memory. Export saves the filtered view under %LOCALAPPDATA%\TraceDesk as JSON Lines. These files can contain sensitive paths, domains, addresses and usernames. They remain local until you move or share them. Click Replay to select a saved JSONL file. Move the slider to inspect activity at a particular event and click Resume to return to live data.

## Build

Use Rust stable with the Windows x64 MSVC toolchain. Run cargo build --locked --release. The executable is target\release\trace-desk.exe. Run cargo test for unit and live integration tests. The live tests expect readable Windows Firewall history and loopback networking.

## Package and publish

On Windows x64 with PowerShell 7.3+, the .NET 8 SDK and the Rust MSVC toolchain, run `./packaging/build.ps1` followed by `./packaging/verify.ps1`. The build installs WiX locally and writes the EXE, MSI and SHA-256 checksums to `dist/`. Verification checks the embedded administrator manifest and compares the MSI payload with the portable build. CI also installs and uninstalls the package on a clean Windows runner.

For a manual GitHub build, open [Build Windows release](https://github.com/sajjadmrx/Trace/actions/workflows/windows.yml), choose **Run workflow** and select **main**. Leave **Publish** unchecked for a downloadable build artifact. To publish a new release, first increment the version in Cargo.toml, update Cargo.lock and commit both files. Select **Publish** to create the corresponding version tag and release. CI skips the test that requires existing firewall history on the host.

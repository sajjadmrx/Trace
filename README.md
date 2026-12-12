# Trace for Windows

Run Trace.exe on 64-bit Windows. It starts in the Firewall view. Leave the app open or minimized for monitoring. Closing it ends capture. It does not install a service or change firewall rules or audit settings.

## Investigate a change

- Click Firewall live for the global firewall feed. Select Rules only to focus on rule operations. Clear that checkbox to see profile changes and other firewall events.
- Click a destination or log row for Windows event text, the record number, and available fields such as ModifyingApplication, ModifyingUser, RuleName, ApplicationPath, protocol and ports. The modifying program can be a system service. ApplicationPath is the target of the rule. Unknown actor means Windows supplied no modifying executable.
- Firewall alerts are enabled at launch. Test alert sends a sample through the Windows notification area. Windows notification settings may suppress banners. History does not trigger alerts. Startup listings and routine Hyper-V port changes are logged without desktop alerts.
- This reads the Windows Firewall operational channel. It does not record every packet, the Security audit channel, or third-party firewalls. A recorded change does not establish malicious intent.

## Explore activity

- Click All processes or choose a process on the left. The lines show up to five recent distinct destinations. The sparklines count observed events per second for 24 seconds. A moving point illustrates the relationship, not the amount of traffic.
- Basic mode samples processes and established IPv4/IPv6 TCP sockets every 750 ms. Short-lived activity can be missed. A TCP endpoint alone does not identify a domain or the direction of initiation.
- Run as administrator to request an ETW session for DNS client results, TCP connect/accept, UDP events and selected-process file and registry operations. Select the process before reproducing the activity. File names can be unresolved or inferred from earlier file events. Provider access and event availability vary. Some events may be lost under load. The same connection can appear in ETW and in a TCP sample.
- DNS answers are independent observations. Apps using private DNS may bypass Windows DNS events. No HTTPS decryption or request body capture. A firewall event without a PID matches by executable name only, including other instances.
- Selecting a different process resets the event category. Search the log for an app that already exited. Use Pause view to inspect a snapshot. Monitoring and desktop alerts continue.

## Save history

The app loads up to 120 recent firewall records and retains 2,000 firewall events plus 20,000 other events in memory. Export saves the filtered view under %LOCALAPPDATA%\TraceDesk as JSON Lines. These files can contain sensitive paths, domains, addresses and usernames. They remain local until you move or share them. Replay opens the latest export. Drag an earlier JSONL file onto the window to review it. Move the slider to inspect activity at a particular event and click Resume to return to live data.

## Build

Use Rust stable with the Windows x64 MSVC toolchain. Run cargo build --locked --release. The executable is target\release\trace-desk.exe. Run cargo test for unit and live integration tests. The live tests expect readable Windows Firewall history and loopback networking.

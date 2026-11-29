Software made by GrokAI

# trapsnmp

Comments in this README were made by ClaudeAI.

Python gateway that receives SNMP traps and informs, then publishes each one as OPC UA variables and a `SnmpTrapEvent`.

Supports SNMPv1, SNMPv2c, and SNMPv3 (`noAuthNoPriv`, `authNoPriv`, `authPriv`). SNMPv3 auth can be MD5, SHA, or SHA-256. Privacy can be DES or AES-128. A known user is localized to whatever engine ID the sender uses.

## Run

Requires Python 3.10+.

```bash
pip install -r requirements.txt
python -m trapsnmp
```

- Console: `http://127.0.0.1:8888/` and `https://127.0.0.1:8888/` — sign in with password `P@ssw0rd`. Yokogawa CI Server already uses TCP 8080 and 8443 (CI Portal / CI View) and TCP 443 and 80, so the console stays on 8888. Set `TRAPSNMP_PORT`, or `port` under `[console]` in `data/trapsnmp.ini`, only if 8888 is also taken. Do not use 8080, 8443, 80, or 443.
- SNMP traps: UDP 162 by default, then UDP 1162 if 162 is taken. Set another listen port on the Access page (`trap_port` under `[snmp]`), or set `TRAPSNMP_TRAP_PORT` to bind only that port with no fallback. UDP 161 is not used for traps. A saved port is used the next time the gateway starts. Point each GE master trap destination at the port shown in the status line.
- OPC UA: `opc.tcp://127.0.0.1:4840/trapsnmp/`
- Namespace: `urn:trapsnmp:snmp`

## Windows service

Yes. Right-click `windows\install-service.bat` and choose **Run as administrator**, or on the Config page turn on **Run as a Windows service**. That installs pywin32, registers a service named **trapsnmp**, and starts it. Windows starts the service at boot as Local System, before anyone signs in, and restarts the gateway if that process exits. No console window has to stay open. Closing one does not stop the web server: the service starts it again. The page stays at `https://127.0.0.1:8888/`. Output is appended to `data\trapsnmp.log`. `services.msc` lists it as trapsnmp. The service name is **trapsnmp**. It does not appear in the Windows Start menu. Press Win+R, type `services.msc`, and look for trapsnmp. The Config page has **Start**, **Stop**, and **Delete**. Start registers the service if it is missing and runs it. Approve the administrator prompt or nothing is created. Stop leaves it installed. Delete stops it and removes it. If the service itself is serving the page, Stop and Delete close the page. A failed install is written to `data\service-install.log`.

Stop the copy you started by hand before installing, so UDP 162 and OPC UA 4840 are free. The installer also removes the startup task from `install-autorun.bat` if that task exists, so the gateway is not started twice.

`windows\remove-service.bat` (as administrator) stops and removes the service.

`windows\install-autorun.bat` is only a scheduled task. Use the service instead of that task.

The default SNMPv3 user is `trapsnmp`, authPriv, SHA passphrase `trapsnmp-auth`, AES passphrase `trapsnmp-priv`. Communities `public` and `private` are accepted. More communities and users can be added from the console.

Each trap is written under `Objects/trapsnmp` (`Latest.*`, recent slots, gateway counters) and raised as `SnmpTrapEvent`. The GE radio values are under `Radios`. An optional upstream client writes each trap to a SQLite queue (`data/upstream-queue.sqlite3`) and delivers it in order after the OPC UA write succeeds. A full queue refuses new traps and does not drop the ones already stored. Messages for a previous endpoint stay held until that endpoint is selected again. The old `upstream-queue.json` file is not imported automatically.

The built-in SNMP agent answers Get, GetNext, GetBulk, and Set on UDP 161, or on UDP 1161 when 161 is already taken. It can forward the latest trap to configured destinations. Traps are not received on 161.

## GE Orbit radios

The Radios page polls each GE Orbit LN master on its own timer. A timeout on one master does not delay the other six. Each table walk waits at most 90 seconds (`TRAPSNMP_WALK_TIMEOUT`, 5 to 600). At most 7 walks run at once (`TRAPSNMP_MAX_WALKS`, 1 to 21). A walk that exceeds 8192 remote varbinds, 256 LN varbinds, or 16384 endpoint varbinds is rejected and is not treated as a full inventory. `MasterN.Diagnostics` reports the last success, the error, the failure count, and the poll duration for Remote, Ln, and Endpoint. The poll interval is 15 seconds (5 to 300 on the Config page). The same poll also writes `Ln1` through `Ln4` from `mIfLnStatusEntry` and `Endpoint1` through `Endpoint1024` from `mIfLnStatusEndpointEntry`. An endpoint keeps the Endpoint slot of its MAC address, and a remote keeps its Remote slot. The slot does not move when it disconnects, reconnects, the gateway restarts, or the master IP address changes. A slot that already has a MAC is never given to another radio, even when all 255 remote slots or all 1024 endpoint slots are in use. A poll that collected the whole table marks a missing radio absent. A trap updates only the radio it names. A new MAC is written to the settings file before it is published, and the same MAC is not given to a second master. Simulated rows are marked as simulated and are not stored in those slots. The display name drops the `mIfLnStatusConnRem`, `mIfLnStatusEndpoint`, or `mIfLn` prefix. The node path keeps the MIB name. The master IP, community, port, and poll interval are set on the Config page.

The Simulation page can simulate those columns for Remote1 through Remote255 on one RSSI sine wave, with a random offset per remote. The wave period is 30 seconds and the step is 10 seconds. It stays stopped until you start it.

## OPC UA security

The server still accepts an anonymous session on security None. It also offers Basic256Sha256, Aes128-SHA256-RSA-OAEP, and Aes256-SHA256-RSA-PSS, in Sign and SignAndEncrypt. The application certificate is created on first start under `data/pki/own/`. A client certificate that is not trusted is stored in `data/pki/rejected` and can be accepted from the Publish page. Accepted certificates are stored in `data/pki/trusted/certs`. Accept, reject, and delete are written to disk and loaded again on the next start.

The internal OPC UA session stays stopped at startup. Start it from the Publish page. A saved "on" setting is not restored.

A username token is offered as well. On the open endpoint the password is encrypted with Basic256Sha256 and the server certificate. The first user is `trapsnmp` / `trapsnmp`.

## Settings

Communities, SNMPv3 users, up to seven GE master addresses, the agent, tag filters, upstream OPC UA, OPC UA users, and the last remote values are stored in `data/trapsnmp.ini` and loaded on the next start. The file is mode `0600`. Set `TRAPSNMP_DATA` to choose that folder. Otherwise an existing `/workspace/data` is used, then `./data`. The private key is not written into that file. The master addresses are `[master]` `host` and `host2` through `host7`. The defaults are 192.168.1.10, .20, .30, .40, .50, .60, and .70. Each master has its own OPC UA remotes: `Master1.Remote1` through `Master1.Remote255`, and the same through `Master7`. A node id looks like `ns=2;s=Master1.Remote1.mIfLnStatusConnRemRssi`.

The console password is `P@ssw0rd`. It is stored in `[console]` of `data/trapsnmp.ini`. Use `P@ssw0rd` to sign in. Edit that line and restart only if you want a different password. Ten wrong passwords from one address lock it out for 5 minutes. Wrong passwords are forgotten after an hour, and a sign-in lasts 12 hours.

## Console HTTPS

`https://127.0.0.1:8888/` encrypts the password and the session cookie. `http://127.0.0.1:8888/` still works on the same port. If 8888 is also taken, set `TRAPSNMP_PORT` or `[console] port` and restart.

Chrome shows **Not secure** until Windows trusts the trapsnmp authority. Allowing the warning does not turn that into a padlock, and Chrome blocks `https://127.0.0.1:8888/trust-windows.bat` while the certificate is still untrusted.

1. Open [http://127.0.0.1:8888/trust-windows.bat](http://127.0.0.1:8888/trust-windows.bat) and save the file. Use **http**, not https.
2. Right-click `trust-windows.bat` and choose **Run as administrator**. It puts the trapsnmp authority in Trusted Root Certification Authorities.
3. Quit Chrome completely. Closing the tab is not enough. Then open `https://127.0.0.1:8888/` again.

The address bar then shows the lock. The authority is valid for 15 years, and so is the server certificate it signs.

The RSSI sine stays stopped at startup. Start it from the Simulation page. Each step is 10 seconds.

## Running continuously

- Memory stays flat under steady trap traffic. Lists, logs, sessions, and queues all have fixed sizes. Trap values stay in `Latest` and `Recent`; new trap OIDs do not add OPC UA nodes.
- Each SNMPv3 sender engine ID gets its own copy of the user; at most 1,024 are kept, oldest dropped first.
- The OPC UA certificate is valid for 15 years. Within 30 days of expiry the gateway warns once a day in the log and trace, and a restart renews it (clients then trust the new one).
- An unreachable GE master is logged once when polling starts failing and once when it recovers.
- Logs go to standard output. Run the gateway under systemd or another service manager that rotates logs.
- The RSSI sine updates the Remote tags for all seven masters every 10 seconds. Leave it off on a production gateway.

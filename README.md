# Enterprise SOC and Threat Detection Lab

Investigate eight synthetic observations from one Linux endpoint. The timeline starts with a firewall pass and an SSH connection burst, then records five authentication failures and a sudo command run as root. A sample MISP attribute identifies the source address. All examples run from this directory.

## Screenshots

**Lab replay.** Eight synthetic records appear in time order, from the firewall pass through the privileged execution.

![Packet Ledger showing eight replay records, three findings and seven IOC sightings](screenshots/lab-replay.png)

**Authentication log.** Searching the imported sample log for `192.0.2.45` isolates five failed SSH logins.

![Five matching SSH authentication failures from auth.log](screenshots/ssh-log.png)

**Packet inspection.** Opening frame 1 of the sample PCAP shows a TCP connection attempt to port 22 on `192.0.2.10`.

![Frame detail with source and destination addresses and TCP ports](screenshots/packet-detail.png)

## Run the offline case

Open [Packet Ledger](dashboard/dist/index.html) in your browser. Drop a classic PCAP, UTF-8 text log, or newline-delimited JSON file onto **Open evidence file**. Click a record number for its details. Capture records include frame length and capture time. Ethernet IPv4 TCP/UDP records also include addresses and ports when available. Other link types retain frame metadata. Convert PCAPNG to classic PCAP before import. The viewer accepts up to 16 MiB and 50,000 records per file. Log lines without a parseable timestamp retain their original text. Findings and IOC filters use fields present in imported events. For correlated Wazuh records, import the output of soc.py. Files stay in the browser tab.

```powershell
python soc.py
```

Expect one suspected brute-force finding on the fifth failure, one privileged-execution finding, and seven sightings of demo indicator 192.0.2.45. The sudo record has no source address. Pivot on host and time to investigate whether the events share a session. Verify the account, command and change ticket before escalating.

## Open the case in Kibana

With Docker Compose and Linux containers available, run the following in PowerShell.

```powershell
New-Item -ItemType Directory -Force runtime/inbox,runtime/es
python soc.py | Set-Content -Encoding ascii runtime/inbox/demo.ndjson
docker compose up -d
```

Open http://localhost:5601 after startup. Under Stack Management → Saved Objects, import `dashboards.ndjson`. Open **Authentication and privilege review** and **MISP indicator sightings** from Dashboards. Set the time picker to include the replay. If the tables are empty, check `docker compose logs logstash` and confirm the file contains eight separate JSON lines. Stop with `docker compose down`. Elasticsearch persists in runtime/es. This single-node configuration uses a private Compose network with only Kibana published on loopback.

## Wire an isolated virtual lab

1. Create a host-only management network and a separate endpoint network. Give the pfSense VM an interface on each. Route monitored traffic through pfSense and enable logging on the relevant pass/block rules. Send firewall logs to a syslog collector on the management network. Keep endpoint and sensor clocks synchronized.
2. Attach a Snort 3 sensor to a mirrored endpoint interface. Set HOME_NET to the endpoint subnet, include local.rules, and validate with `snort -T -c /etc/snort/snort.lua -R local.rules`. Enable alert logging. SID 1000001 indicates repeated SSH connections and 1000002 covers RDP. Retransmissions and monitoring can trigger both signatures. Confirm authentication outcomes in endpoint logs.
3. Enroll the Linux endpoint with a Wazuh manager and collect its SSH and sudo authentication logs. On a collector with a readable manager alert stream, run `tail -n0 -F /var/ossec/logs/alerts/alerts.json | python3 soc.py --stdin --feed live-misp.json >> runtime/inbox/live.ndjson`. The processor accepts Wazuh JSON alerts directly. For network sensors, map collector output to the normalized JSON schema shown by `python soc.py` using pfSense source IP, destination hostname, action and timestamp, or Snort source IP, destination hostname and SID. Use action ssh_burst for SID 1000001. Feed normalized records through the same processor for IOC matching. Network log mapping depends on your collector and is manual.
4. In MISP enable and fetch your chosen feed, then ingest its attributes into searchable events. Export an attributes/restSearch JSON response filtered to ip-src and to_ids into live-misp.json (see sample-misp.json for the shape). Supply that file with --feed. Refresh the export and restart the reader to load new indicators. The reader matches exact source addresses and records the MISP event ID. Feed snapshots and the 60-second correlation window are local to each reader process. Supply authentication records in event-time order.
5. For a live acceptance check, locate a single approved test login failure in Wazuh, then find the same host and timestamp in Kibana Discover. Compare a logged firewall connection with the corresponding sensor interface and endpoint. Record the original events, MISP event ID, disposition and analyst reasoning for each case.

The offline case requires only Python 3.11+. Live mode requires separately provisioned pfSense, Snort, Wazuh and MISP. Vendor references cover [Wazuh alert output](https://documentation.wazuh.com/current/user-manual/manager/alert-management.html) and [Snort rate thresholds](https://docs.snort.org/rules/options/post/detection_filter).

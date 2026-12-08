# A two-minute investigation

Open ../dashboard/dist/index.html. The files in this folder are synthetic evidence. Both use UTC and documentation-only IP addresses.

1. Open **ssh-session-start.pcap**. Select frame 1. Show the TCP connection attempt from 192.0.2.45 to 192.0.2.10 on destination port 22. Ask aloud what evidence would tell you whether authentication succeeded. An SSH connection alone cannot answer that.
2. Open **auth.log** and search for **192.0.2.45**. Five failures from the same address appear in eight seconds. Open record 1 to show the original sshd message. Clear the search to reveal the later sudo entry. It names the same account, but attributing it to that remote session would require a successful-login record and a matching session or TTY.
3. Select **Load sample**, then **Findings**. This separate replay shows the centralized detection output. Inspect the brute-force finding and show failure_count and misp_event_id. The Python correlator groups failures by source IP and host, using a sliding 60-second window. The MISP match comes from the bundled indicator snapshot.

If asked about deployment, describe what you demonstrated: local packet parsing, log inspection and replay-based correlation. The project also includes Snort rules, an ELK deployment configuration, Kibana saved objects and a virtual lab guide. Live sensor connectivity and ELK deployment require separate verification.

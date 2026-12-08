const replay = [
  {
    "timestamp": "2026-12-08T15:45:09.160327+00:00",
    "action": "firewall_pass",
    "host": "linux-01",
    "source_ip": "192.0.2.45",
    "sensor": "pfSense",
    "user": "",
    "simulation": true,
    "finding": "telemetry",
    "misp_event_id": "demo-42"
  },
  {
    "timestamp": "2026-12-08T15:45:10.160327+00:00",
    "action": "ssh_burst",
    "host": "linux-01",
    "source_ip": "192.0.2.45",
    "sensor": "Snort",
    "user": "",
    "simulation": true,
    "finding": "ssh_connection_burst",
    "misp_event_id": "demo-42"
  },
  {
    "timestamp": "2026-12-08T15:45:11.160327+00:00",
    "action": "auth_failure",
    "host": "linux-01",
    "source_ip": "192.0.2.45",
    "sensor": "Wazuh",
    "user": "analyst",
    "simulation": true,
    "finding": "telemetry",
    "misp_event_id": "demo-42"
  },
  {
    "timestamp": "2026-12-08T15:45:12.160327+00:00",
    "action": "auth_failure",
    "host": "linux-01",
    "source_ip": "192.0.2.45",
    "sensor": "Wazuh",
    "user": "analyst",
    "simulation": true,
    "finding": "telemetry",
    "misp_event_id": "demo-42"
  },
  {
    "timestamp": "2026-12-08T15:45:13.160327+00:00",
    "action": "auth_failure",
    "host": "linux-01",
    "source_ip": "192.0.2.45",
    "sensor": "Wazuh",
    "user": "analyst",
    "simulation": true,
    "finding": "telemetry",
    "misp_event_id": "demo-42"
  },
  {
    "timestamp": "2026-12-08T15:45:14.160327+00:00",
    "action": "auth_failure",
    "host": "linux-01",
    "source_ip": "192.0.2.45",
    "sensor": "Wazuh",
    "user": "analyst",
    "simulation": true,
    "finding": "telemetry",
    "misp_event_id": "demo-42"
  },
  {
    "timestamp": "2026-12-08T15:45:15.160327+00:00",
    "action": "auth_failure",
    "host": "linux-01",
    "source_ip": "192.0.2.45",
    "sensor": "Wazuh",
    "user": "analyst",
    "simulation": true,
    "finding": "suspected_brute_force",
    "failure_count": 5,
    "misp_event_id": "demo-42"
  },
  {
    "timestamp": "2026-12-08T15:45:16.160327+00:00",
    "action": "sudo_root",
    "host": "linux-01",
    "source_ip": "",
    "sensor": "Wazuh",
    "user": "analyst",
    "simulation": true,
    "finding": "privileged_execution"
  }
];

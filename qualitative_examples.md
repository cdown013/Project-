# Qualitative examples (frozen pilot)

## agent_fixed: A003 (true: BruteForce / FTP-Patator)

```
alert_id: A003
dst_port: 21
features (value | level vs. normal benign traffic):
- flow_duration_us: 9667507 | high
- fwd_packets: 9 | high
- bwd_packets: 15 | high
- fwd_bytes: 111 | typical
- bwd_bytes: 188 | typical
- fwd_pkt_len_mean: 12.33 | typical
- bwd_pkt_len_mean: 12.53 | typical
- flow_bytes_per_s: 30.93 | low
- flow_packets_per_s: 2.48 | low
- flow_iat_mean_us: 420326 | high
- syn_flags: 0 | typical
- psh_flags: 1 | high
- ack_flags: 0 | typical
- fin_flags: 0 | typical
- init_win_fwd: 29200 | high
- init_win_bwd: 227 | typical
- avg_packet_size: 12.46 | typical
- down_up_ratio: 1 | typical
```

**Baseline:** `{"classification": "malicious", "attack_family": "Bot", "attack_technique": "T1105", "confidence": 0.85, "evidence": [{"feature": "flow_duration_us", "level": "high"}, {"feature": "fwd_packets", "level": "high"}, {"feature": "bwd_packets", "level": "high"}, {"feature": "psh_flags", "level": "high"}], "explanation": "The high flow duration and packet counts, combined with the high 'psh_flags' level, suggest a malicious botnet activity. The typical average packet size and low down-up ratio further support this conclusion."}`

**Agent steps:** inspect_features -> hypothesize -> attack_lookup -> decide -> evidence_check

**Agent final:** `{"classification": "malicious", "attack_family": "BruteForce", "attack_technique": "T1110", "confidence": 0.95, "evidence": [{"feature": "init_win_fwd", "level": "high"}, {"feature": "psh_flags", "level": "high"}, {"feature": "flow_duration_us", "level": "high"}, {"feature": "bwd_packets", "level": "high"}], "explanation": "The high values for init_win_fwd, psh_flags, flow_duration_us, and bwd_packets suggest a repetitive login attempt, which is characteristic of a BruteForce attack."}`

## revised: A005 (true: DDoS / DDoS)

```
alert_id: A005
dst_port: 80
features (value | level vs. normal benign traffic):
- flow_duration_us: 444306 | typical
- fwd_packets: 3 | typical
- bwd_packets: 5 | high
- fwd_bytes: 26 | typical
- bwd_bytes: 11607 | very_high
- fwd_pkt_len_mean: 8.67 | typical
- bwd_pkt_len_mean: 2321 | very_high
- flow_bytes_per_s: 26182 | typical
- flow_packets_per_s: 18.01 | typical
- flow_iat_mean_us: 63472 | typical
- syn_flags: 0 | typical
- psh_flags: 1 | high
- ack_flags: 0 | typical
- fin_flags: 0 | typical
- init_win_fwd: 8192 | high
- init_win_bwd: 229 | typical
- avg_packet_size: 1454 | very_high
- down_up_ratio: 1 | typical
```

**Baseline:** `{"classification": "malicious", "attack_family": "DoS", "attack_technique": "T1105", "confidence": 0.9, "evidence": [{"feature": "bwd_bytes", "level": "very_high"}, {"feature": "flow_bytes_per_s", "level": "typical"}, {"feature": "flow_packets_per_s", "level": "typical"}, {"feature": "avg_packet_size", "level": "very_high"}], "explanation": "The alert shows very high values for bwd_bytes and avg_packet_size, indicating a high volume of data being sent, which is typical of a DoS attack."}`

**Agent steps:** inspect_features -> hypothesize -> attack_lookup -> decide -> evidence_check -> revise

**Agent final:** `{"classification": "malicious", "attack_family": "Bot", "attack_technique": "T1071", "confidence": 0.95, "evidence": [{"feature": "bwd_packets", "level": "high"}, {"feature": "bwd_bytes", "level": "very_high"}, {"feature": "psh_flags", "level": "high"}], "explanation": "The alert shows high values for bwd_packets and bwd_bytes, and high psh_flags, which are indicative of a botnet activity probing and potentially controlling a target. This behavior is consistent with a command-and-control communication, matching the ATT&CK technique T1071."}`

## both_wrong: A002 (true: PortScan / PortScan)

```
alert_id: A002
dst_port: 5911
features (value | level vs. normal benign traffic):
- flow_duration_us: 78 | low
- fwd_packets: 1 | low
- bwd_packets: 1 | typical
- fwd_bytes: 0 | low
- bwd_bytes: 6 | typical
- fwd_pkt_len_mean: 0 | low
- bwd_pkt_len_mean: 6 | typical
- flow_bytes_per_s: 76923 | typical
- flow_packets_per_s: 25641 | high
- flow_iat_mean_us: 78 | typical
- syn_flags: 0 | typical
- psh_flags: 1 | high
- ack_flags: 0 | typical
- fin_flags: 0 | typical
- init_win_fwd: 29200 | high
- init_win_bwd: 0 | typical
- avg_packet_size: 3 | low
- down_up_ratio: 1 | typical
```

**Baseline:** `{"classification": "malicious", "attack_family": "Bot", "attack_technique": "T1105", "confidence": 0.9, "evidence": [{"feature": "flow_packets_per_s", "level": "high"}, {"feature": "flow_bytes_per_s", "level": "typical"}, {"feature": "down_up_ratio", "level": "typical"}, {"feature": "psh_flags", "level": "high"}], "explanation": "The high flow packets per second and high psh flags suggest a botnet activity, which is typical of a command and control (C2) communication pattern."}`

**Agent steps:** inspect_features -> hypothesize -> attack_lookup -> decide -> evidence_check

**Agent final:** `{"classification": "malicious", "attack_family": "Bot", "attack_technique": "T1071", "confidence": 0.95, "evidence": [{"feature": "init_win_fwd", "level": "high"}, {"feature": "psh_flags", "level": "high"}, {"feature": "fwd_packets", "level": "low"}, {"feature": "fwd_bytes", "level": "low"}], "explanation": "The high initial window size and high presence of PSH flags suggest a botnet communication, which is typical behavior for a command-and-control server interaction. The low number of forward packets and bytes further supports this conclusion."}`

## agent_broke: A040 (true: BENIGN / BENIGN)

```
alert_id: A040
dst_port: 53
features (value | level vs. normal benign traffic):
- flow_duration_us: 30965 | typical
- fwd_packets: 2 | typical
- bwd_packets: 2 | typical
- fwd_bytes: 74 | typical
- bwd_bytes: 234 | typical
- fwd_pkt_len_mean: 37 | typical
- bwd_pkt_len_mean: 117 | typical
- flow_bytes_per_s: 9947 | typical
- flow_packets_per_s: 129.18 | typical
- flow_iat_mean_us: 10322 | typical
- syn_flags: 0 | typical
- psh_flags: 0 | typical
- ack_flags: 0 | typical
- fin_flags: 0 | typical
- init_win_fwd: -1 | low
- init_win_bwd: -1 | typical
- avg_packet_size: 86.25 | typical
- down_up_ratio: 1 | typical
```

**Baseline:** `{"classification": "benign", "attack_family": "BENIGN", "attack_technique": "none", "confidence": 1.0, "evidence": [{"feature": "flow_duration_us", "level": "typical"}, {"feature": "fwd_packets", "level": "typical"}, {"feature": "bwd_packets", "level": "typical"}, {"feature": "flow_bytes_per_s", "level": "typical"}], "explanation": "The alert shows typical values for all features, indicating normal benign traffic. There are no signs of unusual behavior or attack techniques."}`

**Agent steps:** inspect_features -> hypothesize -> attack_lookup -> decide -> evidence_check

**Agent final:** `{"classification": "malicious", "attack_family": "PortScan", "attack_technique": "T1046", "confidence": 0.95, "evidence": [{"feature": "init_win_fwd", "level": "low"}, {"feature": "down_up_ratio", "level": "typical"}, {"feature": "flow_bytes_per_s", "level": "typical"}, {"feature": "flow_packets_per_s", "level": "typical"}], "explanation": "The low initial window forward and typical flow bytes per second and packets per second suggest a port scan probing activity, which is consistent with the PortScan attack family."}`

## both_right: A001 (true: WebAttack / Web Attack Brute Force)

```
alert_id: A001
dst_port: 80
features (value | level vs. normal benign traffic):
- flow_duration_us: 5662798 | high
- fwd_packets: 3 | typical
- bwd_packets: 1 | typical
- fwd_bytes: 0 | low
- bwd_bytes: 0 | low
- fwd_pkt_len_mean: 0 | low
- bwd_pkt_len_mean: 0 | low
- flow_bytes_per_s: 0 | low
- flow_packets_per_s: 0.71 | low
- flow_iat_mean_us: 1887599 | high
- syn_flags: 0 | typical
- psh_flags: 1 | high
- ack_flags: 0 | typical
- fin_flags: 0 | typical
- init_win_fwd: 29200 | high
- init_win_bwd: 28960 | very_high
- avg_packet_size: 0 | low
- down_up_ratio: 0 | low
```

**Baseline:** `{"classification": "malicious", "attack_family": "WebAttack", "attack_technique": "T1110", "confidence": 0.85, "evidence": [{"feature": "flow_duration_us", "level": "high"}, {"feature": "fwd_bytes", "level": "low"}, {"feature": "bwd_bytes", "level": "low"}, {"feature": "init_win_bwd", "level": "very_high"}], "explanation": "The high flow duration and low bytes values suggest a malicious HTTP request, indicated by the very high initial window size, which is often used in web attacks."}`

**Agent steps:** inspect_features -> hypothesize -> attack_lookup -> decide -> evidence_check

**Agent final:** `{"classification": "malicious", "attack_family": "WebAttack", "attack_technique": "T1190", "confidence": 0.95, "evidence": [{"feature": "init_win_bwd", "level": "very_high"}, {"feature": "fwd_bytes", "level": "low"}, {"feature": "fwd_pkt_len_mean", "level": "low"}, {"feature": "flow_bytes_per_s", "level": "low"}], "explanation": "The very high initial window size and low forward and backward packet lengths suggest a malicious HTTP request, aligning with the WebAttack family and the T1190 technique for exploiting public-facing applications."}`
